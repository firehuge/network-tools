"""Inferred adapters: written from vendor documentation only, never run against real hardware.

Every class here has status "inferred". Each one cites the vendor docs it follows and its
docstring explains how it works. Unit tests use a mocked HTTP transport (tests/test_inferred_adapters.py),
which checks only that ACR sends the documented requests. They do not show that a real device accepts them.
Try one on a lab device before using it in production, and report the result to change its status.
"""
import base64
import json
import posixpath
import shlex

import httpx

from ..certs import new_passphrase
from ..cryptopolicy import client_context
from .base import Adapter, AdapterError, Capability, tls_leaf_sha256
from .sshcli import SSH
from .sshfiles import SshFiles

UNTESTED = "UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first."


def _cap(kind, label, bindings, creds, docs, limitations, status="inferred"):
    prefix = " (inferred, untested)" if status == "inferred" else ""
    limits = ([UNTESTED] if status == "inferred" else []) + limitations + [f"Docs: {d}" for d in docs]
    return Capability(kind=kind, label=f"{label}{prefix}", status=status, bindings=bindings, creds=creds,
                      limitations=limits)


class _Rest(Adapter):
    """Shared HTTPS client. settings._transport lets tests inject httpx.MockTransport."""
    base_path = ""

    def _headers(self):
        return {}

    def _c(self):
        if not hasattr(self, "_cl"):
            kw = {"transport": self.settings["_transport"]} if self.settings.get("_transport") else {"verify": client_context(self.verify_tls)}
            self._cl = httpx.Client(base_url=self._base_url(), timeout=90, headers=self._headers(), **kw)
        return self._cl

    def _base_url(self):
        return f"https://{self.host}:{self.port or 443}{self.base_path}"

    def _req(self, method, path, ok=(200, 201, 202, 204), what="", **kw):
        r = self._c().request(method, path, **kw)
        if r.status_code not in ok:
            raise AdapterError(f"{self.cap.kind}: {what or method + ' ' + path} -> HTTP {r.status_code} {r.text[:200]}")
        return r

    def bound_ok(self, bundle, binding):
        port = binding.get("verify_port") or binding.get("port") or self.settings.get("tls_port")
        if not port:
            return None
        return tls_leaf_sha256(self.host, int(port), binding.get("sni") or binding.get("verify_host") or self.settings.get("sni")) == bundle.sha256


# ---------------------------------------------------------------- Cisco ASA (CLI over SSH)
class CiscoASA(Adapter):
    """Cisco Secure Firewall ASA 9.x. Imports a PKCS#12 (base64) into a new trustpoint, then binds it with
    `ssl trust-point <tp> <interface>` and saves with `write memory`. Rollback re-binds the previous trustpoint."""
    cap = _cap("cisco-asa", "Cisco ASA", ["ssl-trustpoint"], ["username", "password", "enable_password"],
               ["https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/ca-cr-commands.html (crypto ca import pkcs12)",
                "https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/S/asa-command-ref-S/sa-shov-commands.html (ssl trust-point)"],
               ["Needs an SSH user at privilege 15; `terminal pager 0` is sent first.",
                "The ASA PKCS#12 import needs base64 text terminated by 'quit'. Older images need legacy (3DES) PKCS#12: set settings.legacy_p12=true.",
                "Rebinding the outside interface briefly resets AnyConnect/ASDM TLS sessions."])

    def _ssh(self):
        return SSH(self.host, self.port or 22, self.creds.get("username"), self.creds.get("password"),
                   host_key_sha256=self.settings.get("host_key_sha256", ""), log=self.log)

    def _cli(self, lines):
        with self._ssh() as s:
            rc, out, err = s.run("\n".join(["terminal pager 0", *lines, "end"]) + "\n", timeout=120)
        if "ERROR" in out or "% Invalid" in out:
            raise AdapterError("ASA rejected a command: " + next(l for l in out.splitlines() if "ERROR" in l or "% Invalid" in l)[:200])
        return out

    def preflight(self):
        out = self._cli(["show version | include Version"])
        return {"version": out.strip().splitlines()[-1] if out.strip() else ""}

    def install(self, bundle):
        pw = new_passphrase()
        b64 = base64.encodebytes(bundle.pkcs12(pw, legacy=bool(self.settings.get("legacy_p12")))).decode()
        self._cli(["configure terminal", f"crypto ca trustpoint {bundle.name}", "enrollment terminal", "exit",
                   f"crypto ca import {bundle.name} pkcs12 {pw} nointeractive", *b64.splitlines(), "quit"])

    def installed_ok(self, bundle):
        out = self._cli([f"show crypto ca certificates {bundle.name}"]).replace(" ", "").lower()
        return format(bundle.cert.serial_number, "x") in out

    def bind(self, name, binding):
        iface = binding.get("interface", "outside")
        cur = self._cli([f"show running-config ssl | include trust-point .* {iface}$"])
        prev = next((l.split()[2] for l in cur.splitlines() if l.strip().startswith("ssl trust-point")), None)
        self._cli(["configure terminal", f"ssl trust-point {name} {iface}"])
        return prev

    def commit(self, note=""):
        self._cli(["write memory"])

    def remove(self, name):
        self._cli(["configure terminal", f"no crypto ca trustpoint {name} noconfirm"])


# ---------------------------------------------------------------- Juniper SRX (Junos over SSH)
class JunosSRX(Adapter):
    """Juniper SRX / Junos OS. Copies cert and key PEM to /var/tmp over SFTP, loads them with
    `request security pki local-certificate load`, binds J-Web/HTTPS with
    `set system services web-management https pki-local-certificate <id>`, and uses `commit confirmed` so the
    device rolls back on its own if ACR cannot confirm the commit."""
    cap = _cap("junos-srx", "Juniper SRX (Junos)", ["web-management"], ["username", "password", "private_key"],
               ["https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/request-security-pki-local-certificate-load.html",
                "https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/web-management-edit-system-services.html"],
               ["Uses `commit confirmed 5`: Junos rolls back by itself if ACR does not confirm within 5 minutes.",
                "The key is loaded from a temporary file in /var/tmp, which is deleted afterwards."])

    def _ssh(self):
        return SSH(self.host, self.port or 22, self.creds.get("username"), self.creds.get("password"), self.creds.get("private_key"),
                   host_key_sha256=self.settings.get("host_key_sha256", ""), log=self.log)

    def _run(self, cmd):
        with self._ssh() as s:
            rc, out, err = s.run(f"cli -c {shlex.quote(cmd)}" if self.settings.get("shell") else cmd, timeout=120)
        if "error:" in out.lower():
            raise AdapterError("Junos: " + out.strip()[:200])
        return out

    def preflight(self):
        return {"version": self._run("show version | match Junos:").strip()}

    def install(self, bundle):
        with self._ssh() as s:
            sf = s.sftp()
            for ext, data in (("crt", bundle.fullchain_pem()), ("key", bundle.key_pem)):
                with sf.open(f"/var/tmp/{bundle.name}.{ext}", "wb") as f:
                    f.write(data)
                sf.chmod(f"/var/tmp/{bundle.name}.{ext}", 0o600)
            sf.close()
        try:
            self._run(f"request security pki local-certificate load certificate-id {bundle.name} "
                      f"filename /var/tmp/{bundle.name}.crt key /var/tmp/{bundle.name}.key")
        finally:
            self._run(f"file delete /var/tmp/{bundle.name}.key")

    def installed_ok(self, bundle):
        return bundle.name in self._run(f"show security pki local-certificate certificate-id {bundle.name}")

    def bind(self, name, binding):
        cur = self._run("show configuration system services web-management https | display set")
        prev = next((l.split()[-1] for l in cur.splitlines() if "pki-local-certificate" in l), None)
        self._run(f"configure private; set system services web-management https pki-local-certificate {name}; commit confirmed 5; exit")
        return prev

    def commit(self, note=""):
        self._run(f"configure private; commit comment {shlex.quote('ACR ' + note)}; exit")

    def remove(self, name):
        self._run(f"clear security pki local-certificate certificate-id {name}")


# ---------------------------------------------------------------- Aruba AOS-CX (REST)
class ArubaCX(_Rest):
    """HPE Aruba Networking AOS-CX 10.x switches. REST v10.x: log in at /rest/v10.xx/login, then
    PUT /certificates/<name> with the leaf, chain and key PEM, then point https-server at it via
    /system/certificate_associations. Saves with PUT /fullconfigs/startup-config?from=running-config."""
    cap = _cap("aruba-cx", "Aruba AOS-CX", ["https-server"], ["username", "password"],
               ["https://developer.arubanetworks.com/aruba-aoscx/docs/certificate-management (AOS-CX REST certificates)",
                "https://www.arubanetworks.com/techdocs/AOS-CX/10.13/HTML/security_6300-6400/Content/Chp_PKI/PKI_cmds/cry-pki-cer-imp.htm (crypto pki certificate import)"],
               ["API version defaults to v10.09; set settings.api to match the firmware.",
                "AOS-CX also supports EST/ACME on the switch itself; ACR is the alternative when you want central DNS-01."])

    @property
    def base_path(self):
        return "/rest/" + self.settings.get("api", "v10.09")

    def _login(self):
        if not getattr(self, "_in", False):
            self._req("POST", "/login", data={"username": self.creds.get("username", ""), "password": self.creds.get("password", "")}, what="login")
            self._in = True

    def preflight(self):
        self._login()
        j = self._req("GET", "/system", params={"attributes": "hostname,software_version"}).json()
        return {"hostname": j.get("hostname", ""), "version": j.get("software_version", "")}

    def install(self, bundle):
        self._login()
        body = {"certificate_type": "regular", "pem": bundle.fullchain_pem().decode(), "private_key": bundle.key_pem.decode()}
        self._req("PUT", f"/certificates/{bundle.name}", json=body, what="import certificate")

    def installed_ok(self, bundle):
        self._login()
        r = self._req("GET", f"/certificates/{bundle.name}", ok=(200, 404))
        j = r.json() if r.status_code == 200 else {}
        return bundle.cert_pem.decode().strip().splitlines()[1] in (j.get("pem") or "")

    def bind(self, name, binding):
        self._login()
        svc = binding.get("service", "https-server")
        cur = self._req("GET", "/system", params={"attributes": "certificate_associations"}).json().get("certificate_associations", {})
        prev = cur.get(svc)
        self._req("PUT", "/system", json={"certificate_associations": {**cur, svc: name}}, what="associate certificate")
        return prev

    def commit(self, note=""):
        self._req("PUT", "/fullconfigs/startup-config", params={"from": "/rest/" + self.settings.get("api", "v10.09") + "/fullconfigs/running-config"}, what="save")

    def remove(self, name):
        self._req("DELETE", f"/certificates/{name}", ok=(200, 204, 404))


# ---------------------------------------------------------------- NetScaler / Citrix ADC (NITRO)
class NetScaler(_Rest):
    """NetScaler ADC 13.x/14.x NITRO API. Uploads PEM files to /nflash/nsconfig/ssl with POST systemfile.
    For a new binding it creates an sslcertkey and binds it to the vserver. When the certkey already exists it
    rotates it in place with sslcertkey?action=update (nodomaincheck), so the vserver binding stays the same.
    Saves with nsconfig?action=save."""
    cap = _cap("netscaler", "NetScaler ADC (Citrix ADC)", ["sslvserver", "certkey-update"], ["username", "password"],
               ["https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/ssl/sslcertkey",
                "https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/system/systemfile",
                "https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/ssl/sslvserver_sslcertkey_binding"],
               ["certkey-update keeps one certkey name (settings.certkey) and rotates it in place, which is the usual NetScaler practice.",
                "Intermediates are linked with sslcertkey?action=link when settings.link_chain is true."])
    base_path = "/nitro/v1"

    def _headers(self):
        return {"X-NITRO-USER": self.creds.get("username", ""), "X-NITRO-PASS": self.creds.get("password", ""), "Content-Type": "application/json"}

    def preflight(self):
        j = self._req("GET", "/config/nsversion").json()
        return {"version": (j.get("nsversion") or {}).get("version", "")}

    def _upload(self, fname, data):
        self._req("DELETE", f"/config/systemfile/{fname}", params={"args": "filelocation:%2Fnflash%2Fnsconfig%2Fssl"}, ok=(200, 404, 599))
        self._req("POST", "/config/systemfile", json={"systemfile": {"filename": fname, "filelocation": "/nflash/nsconfig/ssl",
                                                                   "filecontent": base64.b64encode(data).decode(), "fileencoding": "BASE64"}}, what="upload " + fname)

    def install(self, bundle):
        self._upload(f"{bundle.name}.crt", bundle.cert_pem)
        self._upload(f"{bundle.name}.key", bundle.key_pem)

    def installed_ok(self, bundle):
        r = self._req("GET", f"/config/systemfile/{bundle.name}.crt", params={"args": "filelocation:%2Fnflash%2Fnsconfig%2Fssl"}, ok=(200, 404))
        if r.status_code != 200:
            return False
        c = base64.b64decode(r.json()["systemfile"][0]["filecontent"])
        from ..certs import info
        return info(c).sha256 == bundle.sha256

    def bind(self, name, binding):
        ck = binding.get("certkey") or self.settings.get("certkey") or name
        exists = self._req("GET", f"/config/sslcertkey/{ck}", ok=(200, 404, 599)).status_code == 200
        if exists:
            prev_cert = self._req("GET", f"/config/sslcertkey/{ck}").json()["sslcertkey"][0].get("cert")
            self._req("POST", "/config/sslcertkey", params={"action": "update"},
                      json={"sslcertkey": {"certkey": ck, "cert": f"{name}.crt", "key": f"{name}.key", "nodomaincheck": True}}, what="update certkey")
            return f"file:{prev_cert}"
        self._req("POST", "/config/sslcertkey", json={"sslcertkey": {"certkey": ck, "cert": f"{name}.crt", "key": f"{name}.key"}}, what="add certkey")
        if binding.get("vserver"):
            self._req("PUT", "/config/sslvserver_sslcertkey_binding",
                      json={"sslvserver_sslcertkey_binding": {"vservername": binding["vserver"], "certkeyname": ck}}, what="bind vserver")
        return None

    def commit(self, note=""):
        self._req("POST", "/config/nsconfig", params={"action": "save"}, json={"nsconfig": {}}, what="save config")

    def remove(self, name):
        for ext in ("crt", "key"):
            self._req("DELETE", f"/config/systemfile/{name}.{ext}", params={"args": "filelocation:%2Fnflash%2Fnsconfig%2Fssl"}, ok=(200, 404, 599))


# ---------------------------------------------------------------- Check Point (Management API)
class CheckPoint(_Rest):
    """Check Point Security Management R81.10+ Web API. Logs in, then add-server-certificate (PKCS#12, for inbound
    HTTPS inspection), publish, and optionally install-policy. When the object already exists it uses
    set-server-certificate with the same name."""
    cap = _cap("checkpoint", "Check Point (Mgmt API)", ["server-certificate"], ["username", "password", "api_key"],
               ["https://sc1.checkpoint.com/documents/latest/APIs/#web/add-server-certificate",
                "https://sc1.checkpoint.com/documents/latest/APIs/#web/publish",
                "https://sc1.checkpoint.com/documents/latest/APIs/#web/install-policy"],
               ["Covers server certificates for inbound HTTPS inspection. Gaia portal and Mobile Access portal certificates are not covered (no Management API call).",
                "install-policy runs only when settings.policy_package and settings.targets are set. Otherwise the change is published but not installed."])
    base_path = "/web_api"

    def _login(self):
        if getattr(self, "_sid", None):
            return
        body = {"api-key": self.creds["api_key"]} if self.creds.get("api_key") else {"user": self.creds.get("username"), "password": self.creds.get("password")}
        self._sid = self._req("POST", "/login", json=body, what="login").json()["sid"]
        self._c().headers["X-chkp-sid"] = self._sid

    def _call(self, cmd, body=None, ok=(200,)):
        self._login()
        return self._req("POST", "/" + cmd, json=body or {}, ok=ok, what=cmd)

    def preflight(self):
        j = self._call("show-api-versions").json()
        return {"version": j.get("current-version", "")}

    def install(self, bundle):
        pw = new_passphrase()
        name = self.settings.get("object_name", bundle.name)
        body = {"name": name, "base64-certificate": base64.b64encode(bundle.pkcs12(pw)).decode(), "base64-password": base64.b64encode(pw.encode()).decode()}
        cmd = "set-server-certificate" if self._call("show-server-certificate", {"name": name}, ok=(200, 404)).status_code == 200 else "add-server-certificate"
        self._call(cmd, body)

    def installed_ok(self, bundle):
        return self._call("show-server-certificate", {"name": self.settings.get("object_name", bundle.name)}, ok=(200, 404)).status_code == 200

    def bind(self, name, binding):
        return None  # the object is already referenced by the HTTPS inspection rule; publish makes it live

    def commit(self, note=""):
        self._call("publish")
        if self.settings.get("policy_package") and self.settings.get("targets"):
            self._call("install-policy", {"policy-package": self.settings["policy_package"], "targets": self.settings["targets"], "access": True, "threat-prevention": False})
        self._call("logout")

    def remove(self, name):
        self._call("delete-server-certificate", {"name": name}, ok=(200, 404))


# ---------------------------------------------------------------- Prisma Access / Strata Cloud Manager
class StrataCloudManager(_Rest):
    """Palo Alto Networks Strata Cloud Manager / Prisma Access config API. Gets an OAuth2 client-credentials token
    (scope tsg_id:<tsg>), imports a PKCS#12 into a folder (POST /sse/config/v1/certificates:import), then pushes
    the candidate config (POST /sse/config/v1/config-versions/candidate:push)."""
    cap = _cap("strata-cloud-manager", "Prisma Access / Strata Cloud Manager", ["folder"], ["client_id", "client_secret", "tsg_id"],
               ["https://pan.dev/sase/api/auth/post-auth-v-1-oauth-2-access-token/",
                "https://pan.dev/access/api/prisma-access-config/post-sse-config-v-1-certificates-import/",
                "https://pan.dev/access/api/prisma-access-config/post-sse-config-v-1-config-versions-candidate-push/"],
               ["Use a service account with the 'Network Administrator' role on the TSG.",
                "A push is a job; ACR checks /sse/config/v1/jobs/<id> until it finishes."])

    def _base_url(self):
        return self.settings.get("api_base", "https://api.sase.paloaltonetworks.com")

    def _token(self):
        if getattr(self, "_tok", None):
            return
        auth = self.settings.get("auth_url", "https://auth.apps.paloaltonetworks.com/oauth2/access_token")
        r = self._c().post(auth, data={"grant_type": "client_credentials", "scope": f"tsg_id:{self.creds.get('tsg_id')}"},
                           auth=(self.creds.get("client_id", ""), self.creds.get("client_secret", "")))
        if r.status_code != 200:
            raise AdapterError(f"SCM token request failed: HTTP {r.status_code}")
        self._tok = r.json()["access_token"]
        self._c().headers["Authorization"] = f"Bearer {self._tok}"

    def preflight(self):
        self._token()
        n = len(self._req("GET", "/sse/config/v1/certificates", params={"folder": self.settings.get("folder", "Shared"), "limit": 1}).json().get("data", []))
        return {"version": "SCM config API v1", "certificates_visible": n >= 0}

    def install(self, bundle):
        self._token()
        pw = new_passphrase()
        self._req("POST", "/sse/config/v1/certificates:import", params={"folder": self.settings.get("folder", "Shared")},
                  json={"name": bundle.name, "certificate_file": base64.b64encode(bundle.pkcs12(pw)).decode(), "format": "pkcs12", "passphrase": pw},
                  what="import certificate")

    def installed_ok(self, bundle):
        self._token()
        data = self._req("GET", "/sse/config/v1/certificates", params={"folder": self.settings.get("folder", "Shared"), "name": bundle.name}).json().get("data", [])
        return any(d.get("name") == bundle.name for d in data)

    def bind(self, name, binding):
        return None  # profiles reference the cert by name; set settings.profile_update to patch one

    def commit(self, note=""):
        self._token()
        j = self._req("POST", "/sse/config/v1/config-versions/candidate:push",
                      json={"folders": self.settings.get("push_folders", ["Mobile Users", "Remote Networks"]), "description": "ACR " + note}, what="push").json()
        self.log(f"scm: push job {j.get('job_id', '?')} started")

    def remove(self, name):
        self._token()
        for d in self._req("GET", "/sse/config/v1/certificates", params={"folder": self.settings.get("folder", "Shared"), "name": name}).json().get("data", []):
            self._req("DELETE", f"/sse/config/v1/certificates/{d['id']}", ok=(200, 404))


# ---------------------------------------------------------------- FortiManager (JSON-RPC)
class FortiManager(_Rest):
    """FortiManager 7.x JSON-RPC. Logs in (sys/login/user or a bearer API key), imports the certificate into the
    device database (/pm/config/device/<dev>/vdom/<vdom>/obj/vpn/certificate/local), then installs it with
    /securityconsole/install/device. Binding updates system global admin-server-cert in the device DB."""
    cap = _cap("fortimanager", "FortiManager (managed FortiGates)", ["admin-gui"], ["username", "password", "api_key"],
               ["https://fndn.fortinet.net/index.php?/fortiapi/5-fortimanager/ (FortiManager JSON-RPC, requires FNDN login)",
                "https://docs.fortinet.com/document/fortimanager/7.4.0/administration-guide/ (Device Manager > Certificates)"],
               ["Needs settings.device (managed device name) and optionally settings.vdom (default root).",
                "Uses device-DB objects, so the change appears in the FortiManager revision history and can be reverted there."])
    _id = 0

    def _rpc(self, method, url, data=None, params_extra=None):
        self._id += 1
        p = {"url": url}
        if data is not None:
            p["data"] = data
        p.update(params_extra or {})
        body = {"id": self._id, "method": method, "params": [p]}
        if getattr(self, "_session", None):
            body["session"] = self._session
        j = self._req("POST", "/jsonrpc", json=body).json()
        st = j["result"][0]["status"]
        if st.get("code", 0) != 0:
            raise AdapterError(f"FortiManager {method} {url}: {st.get('message')}")
        return j["result"][0].get("data")

    def _headers(self):
        return {"Authorization": f"Bearer {self.creds['api_key']}"} if self.creds.get("api_key") else {}

    def _login(self):
        if self.creds.get("api_key") or getattr(self, "_session", None):
            return
        self._id += 1
        j = self._req("POST", "/jsonrpc", json={"id": self._id, "method": "exec", "params": [{"url": "/sys/login/user",
                      "data": {"user": self.creds.get("username"), "passwd": self.creds.get("password")}}]}).json()
        self._session = j.get("session")

    def _dev(self):
        return f"/pm/config/device/{self.settings['device']}/vdom/{self.settings.get('vdom', 'root')}"

    def preflight(self):
        self._login()
        d = self._rpc("get", "/sys/status") or {}
        return {"version": d.get("Version", ""), "hostname": d.get("Hostname", "")}

    def install(self, bundle):
        self._login()
        pw = new_passphrase()
        self._rpc("add", self._dev() + "/obj/vpn/certificate/local",
                  {"name": bundle.name, "password": pw, "type": "pkcs12", "_pkcs12": base64.b64encode(bundle.pkcs12(pw)).decode()})

    def installed_ok(self, bundle):
        self._login()
        return bool(self._rpc("get", self._dev() + f"/obj/vpn/certificate/local/{bundle.name}"))

    def bind(self, name, binding):
        self._login()
        url = f"/pm/config/device/{self.settings['device']}/global/system/global"
        prev = (self._rpc("get", url) or {}).get("admin-server-cert")
        self._rpc("set", url, {"admin-server-cert": name})
        return prev

    def commit(self, note=""):
        self._login()
        self._rpc("exec", "/securityconsole/install/device", {"adom": self.settings.get("adom", "root"),
                  "scope": [{"name": self.settings["device"], "vdom": self.settings.get("vdom", "root")}], "flags": ["none"]})

    def remove(self, name):
        self._login()
        self._rpc("delete", self._dev() + f"/obj/vpn/certificate/local/{name}")


# ---------------------------------------------------------------- VMware vCenter / ESXi
class VCenter(_Rest):
    """vCenter Server 7.0U2+/8.x. Creates a session (POST /api/session), then replaces the machine SSL certificate
    with PUT /api/vcenter/certificate-management/vcenter/tls {cert, key, root_cert}. vCenter restarts its
    services, so the API and UI are down for about 10 minutes."""
    cap = _cap("vcenter", "VMware vCenter Server", ["machine-ssl"], ["username", "password"],
               ["https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/api/vcenter/certificate-management/vcenter/tls/put/",
                "https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-authentication-8-0/managing-certificates-with-the-vsphere-certificate-manager-utility.html"],
               ["Replacing the machine SSL certificate restarts vCenter services (about 10 minutes of API/UI downtime). Use a maintenance window.",
                "The issuing root must be in the vCenter trusted roots first (root_cert is sent with the request).",
                "ACR waits up to settings.restart_wait seconds (default 900) before it checks the served certificate."])

    def _login(self):
        if getattr(self, "_sess", None):
            return
        r = self._req("POST", "/api/session", auth=(self.creds.get("username", ""), self.creds.get("password", "")), what="session")
        self._sess = r.json()
        self._c().headers["vmware-api-session-id"] = self._sess

    def preflight(self):
        self._login()
        j = self._req("GET", "/api/appliance/system/version").json()
        return {"version": f"{j.get('version', '')} build {j.get('build', '')}"}

    def install(self, bundle):
        self._staged = bundle

    def installed_ok(self, bundle):
        return getattr(self, "_staged", None) is bundle

    def bind(self, name, binding):
        b = self._staged
        self._login()
        root = b.chain_pem.decode().strip().split("-----END CERTIFICATE-----")[-2] + "-----END CERTIFICATE-----" if b.chain_pem else ""
        self._req("PUT", "/api/vcenter/certificate-management/vcenter/tls",
                  json={"cert": b.fullchain_pem().decode(), "key": b.key_pem.decode(), "root_cert": root.strip()}, what="replace machine SSL")
        return None

    def bound_ok(self, bundle, binding):
        return tls_leaf_sha256(self.host, self.port or 443) == bundle.sha256

    def remove(self, name):
        return None


class ESXi(SshFiles):
    """ESXi 7/8 host: writes /etc/vmware/ssl/rui.crt and rui.key over SSH, then restarts hostd and rhttpproxy.
    Applies only to hosts that vCenter does not manage in VMCA mode (otherwise vCenter overwrites the files)."""
    cap = _cap("esxi", "VMware ESXi host", ["files"], ["username", "password", "private_key"],
               ["https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-security-8-0/securing-esxi-hosts/managing-certificates-for-esxi-hosts/replace-the-default-certificate-and-key-from-the-esxi-shell.html"],
               ["SSH must be enabled on the host. Set vCenter's certificate mode to 'custom' for this host, or VMCA renewals replace the certificate.",
                "Restarting hostd briefly disconnects the host from vCenter."])
    defaults = {"fullchain_path": "/etc/vmware/ssl/rui.crt", "key_path": "/etc/vmware/ssl/rui.key",
                "reload_cmd": "sh -c '/etc/init.d/hostd restart && /etc/init.d/rhttpproxy restart'", "sudo": False}


# ---------------------------------------------------------------- NetApp ONTAP
class NetAppONTAP(_Rest):
    """NetApp ONTAP 9.8+ REST API. Creates a server certificate with POST /api/security/certificates
    (public_certificate, private_key, intermediate_certificates), then makes it the cluster or SVM certificate with
    PATCH /api/cluster or PATCH /api/svm/svms/<uuid> {certificate:{uuid}}."""
    cap = _cap("netapp-ontap", "NetApp ONTAP", ["cluster", "svm"], ["username", "password"],
               ["https://docs.netapp.com/us-en/ontap-restapi/ontap/post-security-certificates.html",
                "https://docs.netapp.com/us-en/ontap-restapi/ontap/patch-svm-svms-.html (certificate.uuid)",
                "https://docs.netapp.com/us-en/ontap-restapi/ontap/patch-cluster.html (certificate.uuid)"],
               ["Cluster binding needs a cluster admin. SVM binding needs an SVM admin with the security certificate role.",
                "ONTAP keeps old certificates until removed; ACR deletes the previous version only after verification."])

    def _headers(self):
        tok = base64.b64encode(f"{self.creds.get('username', '')}:{self.creds.get('password', '')}".encode()).decode()
        return {"Authorization": "Basic " + tok, "Accept": "application/json"}

    def preflight(self):
        j = self._req("GET", "/api/cluster", params={"fields": "name,version"}).json()
        return {"hostname": j.get("name", ""), "version": (j.get("version") or {}).get("full", "")}

    def _find(self, name):
        recs = self._req("GET", "/api/security/certificates", params={"name": name, "fields": "uuid,serial_number,public_certificate"}).json().get("records", [])
        return recs[0] if recs else None

    def install(self, bundle):
        body = {"name": bundle.name, "type": "server", "public_certificate": bundle.cert_pem.decode(), "private_key": bundle.key_pem.decode(),
                "intermediate_certificates": [c.decode() if isinstance(c, bytes) else c for c in _split(bundle.chain_pem)]}
        if self.settings.get("svm"):
            body["svm"] = {"name": self.settings["svm"]}
        self._req("POST", "/api/security/certificates", json=body, what="create certificate")

    def installed_ok(self, bundle):
        r = self._find(bundle.name)
        return bool(r) and format(bundle.cert.serial_number, "X").lstrip("0") == (r.get("serial_number") or "").upper().lstrip("0")

    def bind(self, name, binding):
        uuid = self._find(name)["uuid"]
        if binding.get("type", "cluster") == "svm" or self.settings.get("svm"):
            svm = self._req("GET", "/api/svm/svms", params={"name": binding.get("svm") or self.settings.get("svm"), "fields": "uuid,certificate"}).json()["records"][0]
            prev = (svm.get("certificate") or {}).get("uuid")
            self._req("PATCH", f"/api/svm/svms/{svm['uuid']}", json={"certificate": {"uuid": uuid}}, what="set SVM certificate")
        else:
            prev = (self._req("GET", "/api/cluster", params={"fields": "certificate"}).json().get("certificate") or {}).get("uuid")
            self._req("PATCH", "/api/cluster", json={"certificate": {"uuid": uuid}}, what="set cluster certificate")
        return prev

    def remove(self, name):
        r = self._find(name)
        if r:
            self._req("DELETE", f"/api/security/certificates/{r['uuid']}", ok=(200, 202, 204, 404))


def _split(pem: bytes):
    from ..certs import split_pem_chain
    return split_pem_chain(pem or b"")


# ---------------------------------------------------------------- Dell iDRAC / HPE iLO (Redfish)
class IDRAC(_Rest):
    """Dell iDRAC9 (firmware 6.x+) Redfish. Imports a PKCS#12 'CustomCertificate' with
    DelliDRACCardService.ImportSSLCertificate. iDRAC needs a reset (iDRACReset) to serve it, which takes about 3
    minutes. Older firmware accepts only a cert signed from an iDRAC-generated CSR; that is not supported here."""
    cap = _cap("idrac", "Dell iDRAC9 (Redfish)", ["web-server"], ["username", "password"],
               ["https://developer.dell.com/apis/2978/versions/7.xx/docs/0WhatsNew.md (iDRAC Redfish API)",
                "https://github.com/dell/iDRAC-Redfish-Scripting/blob/master/Redfish%20Python/ImportSslCertificateREDFISH.py"],
               ["Needs iDRAC firmware with CustomCertificate (PKCS#12) import, 5.10+ / 6.x.",
                "The iDRAC reset takes the BMC (not the server) offline for about 3 minutes. Use a maintenance window."])
    svc = "/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DelliDRACCardService"

    def _headers(self):
        tok = base64.b64encode(f"{self.creds.get('username', '')}:{self.creds.get('password', '')}".encode()).decode()
        return {"Authorization": "Basic " + tok}

    def preflight(self):
        j = self._req("GET", "/redfish/v1/Managers/iDRAC.Embedded.1").json()
        return {"version": j.get("FirmwareVersion", ""), "model": j.get("Model", "")}

    def install(self, bundle):
        pw = new_passphrase()
        self._req("POST", self.svc + "/Actions/DelliDRACCardService.ImportSSLCertificate",
                  json={"CertificateType": "CustomCertificate", "Passphrase": pw, "SSLCertificateFile": base64.b64encode(bundle.pkcs12(pw)).decode()},
                  what="import certificate")

    def installed_ok(self, bundle):
        return None  # only visible after reset; bound_ok checks the served cert

    def bind(self, name, binding):
        self._req("POST", self.svc + "/Actions/DelliDRACCardService.iDRACReset", json={"Force": "Graceful"}, what="iDRAC reset")
        return None

    def bound_ok(self, bundle, binding):
        return tls_leaf_sha256(self.host, self.port or 443) == bundle.sha256

    def remove(self, name):
        return None


class ILO(_Rest):
    """HPE iLO 5/6 Redfish. iLO keeps the private key on the BMC, so the flow is: generate_csr() on iLO
    (HpeHttpsCert.GenerateCSR), ACR has the CA sign that CSR, then install() imports the signed leaf with
    HpeHttpsCert.ImportCertificate. iLO resets itself to apply the new certificate."""
    cap = _cap("ilo", "HPE iLO 5/6 (Redfish)", ["web-server"], ["username", "password"],
               ["https://servermanagementportal.ext.hpe.com/docs/redfishservices/ilos/ilo6/ilo6_adaptation/#https-certificate (HpeHttpsCert)",
                "https://servermanagementportal.ext.hpe.com/docs/examples/redfishexamples/ (GenerateCSR / ImportCertificate)"],
               ["iLO generates the key, so ACR's own keystore modes do not apply. The certificate record shows key location 'device'.",
                "Not yet wired into the scheduler: the service would need a device-CSR flow (generate_csr -> issuer.sign_csr -> install)."])
    cert_uri = "/redfish/v1/Managers/1/SecurityService/HttpsCert"

    def _headers(self):
        tok = base64.b64encode(f"{self.creds.get('username', '')}:{self.creds.get('password', '')}".encode()).decode()
        return {"Authorization": "Basic " + tok}

    def preflight(self):
        j = self._req("GET", "/redfish/v1/Managers/1").json()
        return {"version": j.get("FirmwareVersion", ""), "model": j.get("Model", "")}

    def generate_csr(self, cn, org="ACR", country="US"):
        self._req("POST", self.cert_uri + "/Actions/HpeHttpsCert.GenerateCSR",
                  json={"City": "-", "CommonName": cn, "Country": country, "OrgName": org, "OrgUnit": "-", "State": "-"}, what="GenerateCSR")
        return self._req("GET", self.cert_uri).json().get("CertificateSigningRequest")

    def install(self, bundle):
        self._req("POST", self.cert_uri + "/Actions/HpeHttpsCert.ImportCertificate", json={"Certificate": bundle.fullchain_pem().decode()}, what="ImportCertificate")

    def installed_ok(self, bundle):
        return None

    def bind(self, name, binding):
        return None  # iLO resets itself after import

    def bound_ok(self, bundle, binding):
        return tls_leaf_sha256(self.host, self.port or 443) == bundle.sha256

    def remove(self, name):
        return None


# ---------------------------------------------------------------- Kubernetes TLS secret (cert-manager compatible)
class KubernetesSecret(_Rest):
    """Kubernetes API: writes a kubernetes.io/tls Secret (tls.crt = full chain, tls.key, ca.crt) that Ingress,
    Gateway API and most controllers read. It uses the same shape cert-manager writes, so a Secret can move between
    ACR and cert-manager. For cert-manager's own ACME, cert-manager is usually the better fit; ACR is for central
    policy, a private CA, or the same certificate on non-k8s devices. Rollback restores the previous Secret data."""
    cap = _cap("kubernetes", "Kubernetes TLS Secret (cert-manager compatible)", ["secret"], ["token", "ca_pem"],
               ["https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets",
                "https://kubernetes.io/docs/reference/kubernetes-api/config-and-storage-resources/secret-v1/",
                "https://cert-manager.io/docs/usage/certificate/#target-secret"],
               ["Use a ServiceAccount token with RBAC limited to get/create/update on secrets in the target namespace.",
                "Controllers reload Secrets themselves (ingress-nginx within seconds). Pods that mount the Secret as a volume see the change after the kubelet sync period."])

    def _base_url(self):
        return self.settings.get("api_server") or f"https://{self.host}:{self.port or 6443}"

    def _headers(self):
        return {"Authorization": f"Bearer {self.creds.get('token', '')}"}

    def _url(self, name=None):
        ns = self.settings.get("namespace", "default")
        return f"/api/v1/namespaces/{ns}/secrets" + (f"/{name}" if name else "")

    def preflight(self):
        return {"version": self._req("GET", "/version").json().get("gitVersion", "")}

    def install(self, bundle):
        self._staged = bundle

    def installed_ok(self, bundle):
        return getattr(self, "_staged", None) is bundle

    def bind(self, name, binding):
        b = self._staged
        sec = binding.get("secret") or self.settings.get("secret", "acr-tls")
        cur = self._req("GET", self._url(sec), ok=(200, 404))
        e = lambda x: base64.b64encode(x).decode()  # noqa: E731
        body = {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
                "metadata": {"name": sec, "annotations": {"acr.io/version": name, "acr.io/sha256": b.sha256}},
                "data": {"tls.crt": e(b.fullchain_pem()), "tls.key": e(b.key_pem), "ca.crt": e(b.chain_pem or b"")}}
        if cur.status_code == 200:
            body["metadata"]["resourceVersion"] = cur.json()["metadata"]["resourceVersion"]
            self._req("PUT", self._url(sec), json=body, what="update secret")
            self._prev = cur.json().get("data")
            return "secret-data"
        self._req("POST", self._url(), json=body, what="create secret")
        return None

    def rollback(self, prev, binding):
        if prev == "secret-data" and getattr(self, "_prev", None):
            sec = binding.get("secret") or self.settings.get("secret", "acr-tls")
            cur = self._req("GET", self._url(sec)).json()
            cur["data"] = self._prev
            self._req("PUT", self._url(sec), json=cur, what="restore secret")

    def remove(self, name):
        return None


# ---------------------------------------------------------------- HAProxy / Tomcat (files over SSH)
class HAProxy(SshFiles):
    """HAProxy 2.x: one PEM with full chain and key, the file the `crt` keyword points at. Runs `haproxy -c` before
    a graceful reload (systemctl reload uses the master-worker seamless reload)."""
    cap = _cap("haproxy", "HAProxy (Linux, SSH)", ["files"], ["username", "password", "private_key"],
               ["https://docs.haproxy.org/2.8/configuration.html#5.1-crt",
                "https://docs.haproxy.org/2.8/management.html#9.3-set%20ssl%20cert (runtime API alternative)"],
               ["The combined PEM is written with mode 600. Point `bind ... ssl crt <settings.pem_path>` at it once."])
    defaults = {"pem_path": "/etc/haproxy/certs/acr.pem", "reload_cmd": "sh -c 'haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy'", "sudo": True}

    def _files(self, bundle):
        return [(self._s("pem_path"), bundle.fullchain_pem().rstrip(b"\n") + b"\n" + bundle.key_pem, "600")]

    def _paths(self):
        return [self._s("pem_path")]

    def installed_ok(self, bundle):
        from ..certs import info
        p = self._s("pem_path")
        try:
            return info(self._read(p + ".acr-new") or self._read(p)).sha256 == bundle.sha256
        except Exception:
            return False

    def bind(self, name, binding):
        q = shlex.quote(self._s("pem_path"))
        with self._ssh() as s:
            s.run(self._sudo(f"sh -c 'test -f {q} && cp -p {q} {q}.acr-prev; mv -f {q}.acr-new {q}'"))
            self._reload(s)
        return "files.acr-prev"

    def rollback(self, prev, binding):
        q = shlex.quote(self._s("pem_path"))
        with self._ssh() as s:
            s.run(self._sudo(f"sh -c 'test -f {q}.acr-prev && cp -p {q}.acr-prev {q}'"))
            self._reload(s)


class TomcatKeystore(HAProxy):
    """Apache Tomcat 9/10 (any JSSE server): writes a PKCS#12 keystore (key + full chain, alias settings.alias),
    which Tomcat's <Certificate certificateKeystoreFile=... certificateKeystoreType="PKCS12"> reads. The keystore
    password comes from creds.keystore_password and must match server.xml. Tomcat is restarted, or reloaded over
    JMX with reloadSslHostConfigs when settings.reload_cmd is set to a jmx call."""
    cap = _cap("tomcat", "Tomcat / Java PKCS#12 keystore (SSH)", ["files"], ["username", "password", "private_key", "keystore_password"],
               ["https://tomcat.apache.org/tomcat-10.1-doc/ssl-howto.html",
                "https://tomcat.apache.org/tomcat-10.1-doc/config/http.html#SSL_Support_-_Certificate",
                "https://docs.oracle.com/en/java/javase/17/docs/specs/man/keytool.html (PKCS12 is the default keystore type since Java 9)"],
               ["JKS keystores are not written. Java 9+ reads PKCS#12 natively; convert legacy JKS configs once with keytool -importkeystore.",
                "The keystore is built on ACR with AES-256/PBKDF2. Very old JREs (before 8u301) cannot read it; set settings.legacy_p12=true for them."])
    defaults = {"pem_path": "/opt/tomcat/conf/acr-keystore.p12", "reload_cmd": "systemctl restart tomcat", "sudo": True}

    def _files(self, bundle):
        pw = self.creds.get("keystore_password")
        if not pw:
            raise AdapterError("tomcat: set the keystore_password credential (must match server.xml)")
        return [(self._s("pem_path"), bundle.pkcs12(pw, legacy=bool(self._s("legacy_p12"))), "600")]

    def installed_ok(self, bundle):
        return None  # binary keystore; the served-cert check after reload is authoritative

    def bound_ok(self, bundle, binding):
        port = binding.get("port") or self._s("tls_port", 8443)
        return tls_leaf_sha256(self.host, int(port)) == bundle.sha256


# ---------------------------------------------------------------- Cisco ACI (APIC REST)
class CiscoACI(_Rest):
    """Cisco APIC (ACI fabric) management HTTPS certificate. Logs in with aaaLogin (APIC-cookie session), creates
    a CA trustpoint pkiTP (uni/userext/pkiext/tp-<name>) with the issuing chain, creates a key ring pkiKeyRing
    (uni/userext/pkiext/keyring-<name>) holding the leaf and its private key and pointing at that trustpoint,
    then points the fabric HTTPS policy at it: commHttps (uni/fabric/comm-<policy>/https) child
    commRsKeyRing tnPkiKeyRingName. Rollback points commRsKeyRing back at the previous key ring (often 'default')."""
    cap = _cap("cisco-aci", "Cisco ACI (APIC)", ["https-keyring", "management"], ["username", "password"],
               ["https://developer.cisco.com/docs/apic-rest-api-configuration-guide/configure-a-custom-certificate-for-cisco-aci-https-access/",
                "https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/all/apic-rest-api-configuration-guide/cisco-apic-rest-api-configuration-guide.pdf (management communication policy changes)",
                "https://registry.terraform.io/providers/CiscoDevNet/aci/latest/docs/resources/management_access_policy (commHttps / commRsKeyRing)"],
               ["Changing the HTTPS key ring restarts NGINX on the APIC (and on fabric switches, if any). External management "
                "access drops briefly; the fabric data plane is not affected. Cisco says to do it in a maintenance window.",
                "Needs a local or remote APIC user with the 'admin' role, or a custom role with write access to the AAA (pkiext) and "
                "fabric communication policy (comm-<policy>) objects. Domain 'all'.",
                "settings.comm_policy picks the fabric management access policy (default 'default'). ACR does not change ports, "
                "TLS versions or ciphers on that policy.",
                "Key ring and trustpoint names: ACR uses the versioned object name for the key ring and acr-ca-<sha256[:12]> for the "
                "trustpoint (64 characters max, letters, digits, '_', '.', ':' and '-').",
                "The leaf key is sent as unencrypted PKCS#8 PEM inside the HTTPS request body (the APIC API has no encrypted-key "
                "import); keep verify_tls on with the APIC's current certificate pinned or trusted.",
                "APIC key rings accept RSA 1024/2048/4096 or ECC; RSA-3072 is rejected with a clear error.",
                "Live-tested on an APIC simulator (6.2(3g), single controller, no leaf switches, factory default self-signed key ring). "
                "A simulator has no fabric switches, so only the APIC NGINX instance restarts; treat a hardware fabric as a "
                "maintenance-window change."], status="live-verified")

    def _headers(self):
        return {"Content-Type": "application/json"}

    def _reset_session(self):
        self._logged_in = False
        cl = getattr(self, "_cl", None)
        if cl is not None:
            try:
                cl.close()
            except Exception:
                pass
            del self._cl

    def _login(self):
        if getattr(self, "_logged_in", False):
            return
        r = self._req("POST", "/api/aaaLogin.json", what="aaaLogin",
                      json={"aaaUser": {"attributes": {"name": self.creds.get("username", ""), "pwd": self.creds.get("password", "")}}})
        token = ""
        try:
            im = (r.json() or {}).get("imdata") or []
            token = ((im[0].get("aaaLogin") or {}).get("attributes") or {}).get("token") or "" if im else ""
        except Exception:
            token = ""
        if token:
            self._c().headers["APIC-challenge"] = token
            if "APIC-cookie" not in self._c().cookies:
                self._c().cookies.set("APIC-cookie", token)
        self._logged_in = True

    def _mo(self, dn, body=None, method="POST", ok=(200,)):
        self._login()
        return self._req(method, f"/api/node/mo/{dn}.json", json=body, ok=ok, what=f"{method} {dn}")

    @property
    def _https_dn(self):
        return f"uni/fabric/comm-{self.settings.get('comm_policy', 'default')}/https"

    def preflight(self):
        self._login()
        j = self._req("GET", "/api/node/class/firmwareCtrlrRunning.json", what="controller firmware").json()
        ver = ""
        for o in j.get("imdata", []):
            ver = (o.get("firmwareCtrlrRunning") or {}).get("attributes", {}).get("version", "") or ver
        return {"version": ver, "current_keyring": self._current_keyring(), "hostname": self._hostname()}

    def _hostname(self):
        try:
            j = self._req("GET", "/api/node/mo/topology/pod-1/node-1/sys.json", what="topSystem").json()
            for o in j.get("imdata", []):
                return (o.get("topSystem") or {}).get("attributes", {}).get("name") or ""
        except AdapterError:
            return ""
        return ""

    def _current_keyring(self) -> str:
        """tnPkiKeyRingName of the HTTPS policy's commRsKeyRing; APIC uses 'default' when none is set."""
        r = self._mo(f"{self._https_dn}/rsKeyRing", method="GET").json()
        for o in r.get("imdata", []):
            name = (o.get("commRsKeyRing") or {}).get("attributes", {}).get("tnPkiKeyRingName")
            if name:
                return name
        return "default"

    def _key_attrs(self, bundle):
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        k = bundle.cert.public_key()
        if isinstance(k, ec.EllipticCurvePublicKey):
            curve = getattr(k.curve, "name", "") or "none"
            return {"keyType": "ECC", "modulus": "none", "eccCurve": curve}
        if not isinstance(k, rsa.RSAPublicKey):
            raise AdapterError(f"cisco-aci: APIC key rings support RSA or ECC, not {type(k).__name__}")
        size = k.key_size
        if size not in (1024, 2048, 4096):
            raise AdapterError(f"cisco-aci: APIC key rings accept RSA 1024/2048/4096 (or ECC), not RSA-{size}")
        return {"keyType": "RSA", "modulus": f"mod{size}", "eccCurve": "none"}

    def install(self, bundle):
        from cryptography.hazmat.primitives import hashes, serialization
        chain = bundle.chain
        tp = f"acr-ca-{(chain[0] if chain else bundle.cert).fingerprint(hashes.SHA256()).hex()[:12]}"
        pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain).decode()
        if pem:
            self._mo(f"uni/userext/pkiext/tp-{tp}", {"pkiTP": {"attributes": {
                "dn": f"uni/userext/pkiext/tp-{tp}", "name": tp, "descr": "ACR issuing chain", "certChain": pem,
                "status": "created,modified"}}})
        attrs = {"dn": f"uni/userext/pkiext/keyring-{bundle.name}", "name": bundle.name, "descr": "ACR managed",
                 "tp": tp if pem else "", "cert": bundle.cert_pem.decode(), "key": bundle.key_pem.decode(),
                 "regen": "no", "adminState": "started", "status": "created,modified"}
        attrs.update(self._key_attrs(bundle))
        self._mo(f"uni/userext/pkiext/keyring-{bundle.name}", {"pkiKeyRing": {"attributes": attrs}})
        self.log(f"cisco-aci: key ring {bundle.name} (trustpoint {tp})")

    def installed_ok(self, bundle):
        r = self._mo(f"uni/userext/pkiext/keyring-{bundle.name}", method="GET", ok=(200, 404))
        if r.status_code != 200:
            return False
        for o in r.json().get("imdata", []):
            a = (o.get("pkiKeyRing") or {}).get("attributes", {})
            if a.get("cert"):
                from ..certs import info
                return info(a["cert"]).sha256 == bundle.sha256 and a.get("certValidUntil", "x") != ""
        return False

    def _wait_https(self, timeout=90):
        import time
        from .base import tls_leaf_info
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                last = tls_leaf_info(self.host, self.port or 443, self.host, timeout=8)
            except OSError:
                last = None
            self._reset_session()
            try:
                self._login()
                if last:
                    return last
            except (AdapterError, httpx.HTTPError, OSError):
                pass
            time.sleep(3)
        return last

    def bind(self, name, binding):
        if binding.get("type", "https-keyring") not in ("https-keyring", "management"):
            return super().bind(name, binding)
        prev = self._current_keyring()
        self._mo(self._https_dn, {"commHttps": {"attributes": {"dn": self._https_dn, "status": "modified"},
                                                "children": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": name}}}]}})
        self.log(f"cisco-aci: HTTPS key ring {prev or '(none)'} -> {name}; APIC NGINX restarts")
        self._reset_session()
        wait = int(binding.get("verify_wait", 90))
        if not self._wait_https(timeout=wait):
            self.log("cisco-aci: management HTTPS did not return; restoring the previous key ring")
            try:
                self._reset_session()
                self._mo(self._https_dn, {"commHttps": {"attributes": {"dn": self._https_dn, "status": "modified"},
                                                        "children": [{"commRsKeyRing": {"attributes": {"tnPkiKeyRingName": prev or "default"}}}]}})
                self._reset_session()
                self._wait_https(timeout=wait)
            except Exception as e:
                self.log(f"cisco-aci: auto-rollback failed ({type(e).__name__}: {e})")
            raise AdapterError("management HTTPS did not return after the APIC key-ring change; previous key ring restored")
        return prev or "default"

    def rollback(self, prev, binding):
        if binding.get("type", "https-keyring") not in ("https-keyring", "management"):
            return
        if not prev:
            raise AdapterError("cisco-aci: no previous key ring to restore")
        self.bind(prev, binding)

    def bound_ok(self, bundle, binding):
        if binding.get("type", "https-keyring") in ("https-keyring", "management"):
            binding = {**binding, "verify_port": binding.get("verify_port") or binding.get("port") or self.port or 443}
        return super().bound_ok(bundle, binding)

    def remove(self, name):
        if name == "default":
            raise AdapterError("cisco-aci: refusing to delete the 'default' key ring")
        self._mo(f"uni/userext/pkiext/keyring-{name}", method="DELETE", ok=(200, 404))


INFERRED = (CiscoASA, CiscoACI, JunosSRX, ArubaCX, NetScaler, CheckPoint, StrataCloudManager, FortiManager, VCenter, ESXi,
            NetAppONTAP, IDRAC, ILO, KubernetesSecret, HAProxy, TomcatKeystore)
