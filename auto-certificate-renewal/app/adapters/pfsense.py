"""Netgate pfSense CE / Plus. pfSense has no built-in REST API, so ACR runs a short PHP snippet that uses
pfSense's own certificate functions (cert_import, config_set_path, write_config):
  transport=webgui (default): log in to the web GUI and use Diagnostics > Command Prompt (Execute PHP)
  transport=ssh: `php` over SSH (needs an account with shell access)
Bind: webgui -> system/webgui/ssl-certref, then /etc/rc.restart_webgui.
"""
import base64
import html
import re

import httpx

from ..cryptopolicy import client_context
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .base import Adapter, AdapterError, Capability

_CSRF = re.compile(r"csrfMagicToken\s*=\s*\"([^\"]+)\"|name='__csrf_magic' value=\"([^\"]+)\"")


def _php_str(b: bytes | str) -> str:
    if isinstance(b, str):
        b = b.encode()
    return "base64_decode('" + base64.b64encode(b).decode() + "')"


class PfSense(Adapter):
    cap = Capability(
        kind="pfsense", label="Netgate pfSense", status="live-verified", bindings=["webgui"],
        creds=["username", "password"],
        limitations=[
            "No official REST API: ACR drives pfSense's own PHP certificate functions through the GUI's Execute PHP page (admin privilege 'WebCfg - Diagnostics: Command' required) or SSH.",
            "The ACME package (pfSense-pkg-acme) can renew certificates on the firewall itself, but only for pfSense. ACR keeps all devices on one central schedule.",
            "Rebinding the web GUI restarts it; the session drops for a few seconds.",
        ])

    def _gui(self):
        if not hasattr(self, "_cl"):
            c = httpx.Client(base_url=f"https://{self.host}:{self.port or 443}", verify=client_context(self.verify_tls), timeout=120, follow_redirects=True)
            t = self._csrf(c.get("/").text)
            c.post("/index.php", data={"__csrf_magic": t, "usernamefld": self.creds.get("username"), "passwordfld": self.creds.get("password"), "login": "Sign In"})
            if not self._csrf(c.get("/diag_command.php").text):
                raise AdapterError("pfSense login failed or the account cannot open Diagnostics > Command Prompt")
            self._cl = c
        return self._cl

    @staticmethod
    def _csrf(h):
        m = _CSRF.search(h or "")
        return (m.group(1) or m.group(2)) if m else None

    def php(self, code: str) -> str:
        if self.settings.get("transport") == "ssh":
            from .sshcli import SSH
            with SSH(self.host, 22, self.creds.get("username"), self.creds.get("password"),
                     host_key_sha256=self.settings.get("host_key_sha256", ""), log=self.log) as s:
                rc, out, err = s.run("php -q", stdin_data="<?php\n" + code + "\n")
                return out
        c = self._gui()
        t = self._csrf(c.get("/diag_command.php").text)
        r = c.post("/diag_command.php", data={"__csrf_magic": t, "txtPHPCommand": code, "submit": "EXECPHP"})
        m = re.search(r"(?s)<pre[^>]*>(.*?)</pre>", r.text)
        return html.unescape(m.group(1)) if m else ""

    def _run(self, code, what):
        out = self.php('require_once("config.inc"); require_once("certs.inc");\n' + code)
        if "ACR_OK" not in out:
            raise AdapterError(f"pfSense {what} failed: {out.strip()[:300]}")
        return out.split("ACR_OK", 1)[1].strip()

    def preflight(self):
        out = self._run('echo "ACR_OK " . json_encode(["hostname" => config_get_path("system/hostname") . "." . config_get_path("system/domain"), "version" => trim(file_get_contents("/etc/version"))]);', "identity")
        import json
        j = json.loads(out)
        self.log(f"pfsense: {j['hostname']} {j['version']}")
        return j

    def install(self, bundle):
        chain = "".join(
            f'$ca = ["refid" => uniqid(), "descr" => "acr-ca-{c.fingerprint(hashes.SHA256()).hex()[:12]}"];'
            f'$pem = {_php_str(c.public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM))};'
            '$have = false; foreach (config_get_path("ca", []) as $x) { if (base64_decode($x["crt"]) == $pem) { $have = true; } }'
            'if (!$have) { ca_import($ca, $pem); $cas = config_get_path("ca", []); $cas[] = $ca; config_set_path("ca", $cas); }\n'
            for c in bundle.chain)
        code = (chain +
                f'$cert = ["refid" => uniqid(), "descr" => "{bundle.name}"];'
                f'cert_import($cert, {_php_str(bundle.cert_pem)}, {_php_str(bundle.key_pem_traditional())});'
                '$certs = config_get_path("cert", []); $certs[] = $cert; config_set_path("cert", $certs);'
                f'write_config("ACR: imported {bundle.name}"); echo "ACR_OK " . $cert["refid"];')
        ref = self._run(code, "import")
        self.log(f"pfsense: imported {bundle.name} (refid {ref})")

    def _get(self, name):
        out = self._run(f'foreach (config_get_path("cert", []) as $c) {{ if ($c["descr"] == "{name}") {{ echo "ACR_OK " . $c["refid"] . " " . $c["crt"]; exit; }} }} echo "ACR_OK -";', "lookup")
        if out == "-":
            return None, None
        ref, crt = out.split(" ", 1)
        return ref, base64.b64decode(crt)

    def installed_ok(self, bundle):
        ref, pem = self._get(bundle.name)
        return bool(pem) and x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() == bundle.sha256

    def bind(self, name, binding):
        if binding.get("type") != "webgui":
            return super().bind(name, binding)
        ref, _ = self._get(name)
        if not ref:
            raise AdapterError(f"{name} not found on pfSense")
        prev_ref = self._run('echo "ACR_OK " . config_get_path("system/webgui/ssl-certref", "");', "read webgui")
        prev = self._run(f'foreach (config_get_path("cert", []) as $c) {{ if ($c["refid"] == "{prev_ref}") {{ echo "ACR_OK " . $c["descr"]; exit; }} }} echo "ACR_OK ";', "read webgui name") or None
        self._run(f'config_set_path("system/webgui/ssl-certref", "{ref}"); write_config("ACR: webGUI certificate {name}");'
                  'mwexec_bg("/bin/sh -c \'sleep 3; /etc/rc.restart_webgui\'"); echo "ACR_OK";', "bind webgui")
        if hasattr(self, "_cl"):
            del self._cl  # GUI restarts; log in again next time
        self.log(f"pfsense: webGUI -> {name} (was {prev})")
        return prev

    def remove(self, name):
        self.guard_name(name)
        self._run(f'$inuse = config_get_path("system/webgui/ssl-certref", ""); $keep = [];'
                  f'foreach (config_get_path("cert", []) as $c) {{ if ($c["descr"] == "{name}" && $c["refid"] != $inuse) {{ continue; }} $keep[] = $c; }}'
                  f'config_set_path("cert", $keep); write_config("ACR: removed {name}"); echo "ACR_OK";', "remove")
        self.log(f"pfsense: removed {name}")

    def inventory(self):
        import json
        from .base import pem_row
        out = self._run('$r = []; $gui = config_get_path("system/webgui/ssl-certref", "");'
                        'foreach (config_get_path("cert", []) as $c) { $r[] = ["n" => $c["descr"], "c" => $c["crt"] ?? "", "k" => !empty($c["prv"]), "g" => ($c["refid"] == $gui)]; }'
                        'foreach (config_get_path("ca", []) as $c) { $r[] = ["n" => $c["descr"], "c" => $c["crt"] ?? "", "k" => false, "ca" => true, "g" => false]; }'
                        'echo "ACR_OK " . json_encode($r);', "inventory")
        rows = []
        for e in json.loads(out):
            rows.append(pem_row(e["n"], base64.b64decode(e["c"]) if e["c"] else b"", has_key=e["k"], ca=e.get("ca", False),
                                used_by=["webgui"] if e["g"] else []))
        return rows
