"""Microsoft IIS on Windows Server over WinRM (HTTPS 5986, NTLM with message encryption).

install   PKCS#12 (PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC) streamed in chunks, imported into
          LocalMachine\\My as a non-exportable key, FriendlyName = the versioned ACR object name.
          Chain certificates go to LocalMachine\\CA (Intermediate Certification Authorities).
bind      HTTP.sys SSL binding for the site's SNI host:port (netsh http update/add sslcert), a single
          atomic swap; returns the previous certificate. rollback rebinds it (or deletes the binding
          if there was none before).
remove    deletes an ACR-created certificate (and its key) only when no SSL binding uses it.
The WinRM HTTPS listener's certificate is pinned by SHA-256 (settings.winrm_cert_sha256) and the
pin is checked before credentials are sent.
"""
import base64
import hashlib
import json

from .base import Adapter, AdapterError, Capability, pem_row, tls_leaf_sha256
from ..certs import new_passphrase

IIS_APPID = "{4dc3e181-e14b-4a21-b022-59fc669b0914}"
CHUNK = 1800


def _ps_str(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


class IIS(Adapter):
    cap = Capability(
        kind="iis", label="Microsoft IIS (WinRM)", status="live-verified", bindings=["iis-site"],
        creds=["username", "password"],
        limitations=["Needs a WinRM HTTPS listener (5986) and a local or domain admin (or a delegated account with cert-store + HTTP.sys rights).",
                     "Binding is per SNI host:port (sslFlags=1) or IP:port when binding.host is empty.",
                     "The private key is imported non-exportable into the machine key store."])

    # --- transport --------------------------------------------------------------------------------
    def _session(self):
        if getattr(self, "_s", None):
            return self._s
        import winrm
        port = int(self.port or 5986)
        pin = (self.settings.get("winrm_cert_sha256") or "").lower().replace(":", "")
        got = tls_leaf_sha256(self.host, port)
        if not pin:
            raise AdapterError(f"set settings.winrm_cert_sha256 to pin the WinRM listener (it presents {got})")
        if got != pin:
            raise AdapterError(f"WinRM listener certificate changed (pinned {pin[:16]}..., got {got[:16]}...); refusing to send credentials")
        self._s = winrm.Session(f"https://{self.host}:{port}/wsman", auth=(self.creds.get("username", ""), self.creds.get("password", "")),
                                transport="ntlm", server_cert_validation="ignore", message_encryption="auto",
                                read_timeout_sec=120, operation_timeout_sec=110)
        return self._s

    @property
    def jea(self):
        """settings.jea_configuration (e.g. "ACR.IIS"): talk to a JEA endpoint instead of a full admin shell."""
        return self.settings.get("jea_configuration") or ""

    def _j(self, cmd, secret=None, **params) -> str:
        if not getattr(self, "_jc", None):
            from ..winrmx import JeaClient, WinRMError
            try:
                self._jc = JeaClient(self.host, int(self.port or 5986), self.settings.get("winrm_cert_sha256", ""),
                                     self.creds.get("username", ""), self.creds.get("password", ""), self.jea)
            except WinRMError as e:
                raise AdapterError(str(e)) from e
        from ..winrmx import WinRMError
        try:
            return self._jc.call(cmd, secret=secret, **params)
        except WinRMError as e:
            raise AdapterError(str(e)) from e

    def _jj(self, cmd, **params):
        out = self._j(cmd, **params)
        return json.loads(out) if out else None

    def ps(self, script: str) -> str:
        full = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'\n" + script + "\nexit 0"
        r = self._session().run_ps(full)
        out = r.std_out.decode(errors="replace").strip()
        if r.status_code != 0:
            import re
            err = " ".join(re.findall(r'<S S="Error">(.*?)</S>', r.std_err.decode(errors="replace"))).replace("_x000D__x000A_", " ")
            raise AdapterError(f"IIS/PowerShell: {(err or out)[:400]}")
        return out

    def psj(self, script: str):
        out = self.ps(script)
        return json.loads(out) if out else None

    # --- contract ---------------------------------------------------------------------------------
    def preflight(self):
        j = self._jj("Get-AcrInfo") if self.jea else self.psj("""$o = Get-CimInstance Win32_OperatingSystem
$iis = (Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\InetStp -ErrorAction SilentlyContinue)
@{hostname=$env:COMPUTERNAME; model=$o.Caption; version=$o.Version; iis=if($iis){"$($iis.MajorVersion).$($iis.MinorVersion)"}else{''}} | ConvertTo-Json -Compress""")
        if not j.get("iis"):
            raise AdapterError("IIS is not installed on this server")
        self.log(f"iis: {j['hostname']} {j['model']} IIS {j['iis']}")
        return j

    def _find(self, name):
        if self.jea:
            return self._jj("Find-AcrCert", FriendlyName=name)
        return self.psj(f"""$c = Get-ChildItem Cert:\\LocalMachine\\My | ? FriendlyName -eq {_ps_str(name)} | Select -First 1
if ($c) {{ @{{thumb=$c.Thumbprint; sha256=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-','').ToLower(); key=$c.HasPrivateKey}} | ConvertTo-Json -Compress }}""")

    def install(self, bundle):
        pw = new_passphrase()
        b64 = base64.b64encode(bundle.pkcs12(pw)).decode()
        if self.jea:
            self._j("Import-AcrPfx", secret=pw, Pfx=b64, FriendlyName=bundle.name)
            self.log(f"iis: imported {bundle.name} into LocalMachine\\My via JEA {self.jea} (+{len(bundle.chain)} chain cert(s) to CA store)")
            return
        tmp = f"C:\\Windows\\Temp\\{bundle.name}-{hashlib.sha256(b64.encode()).hexdigest()[:8]}.b64"
        self.ps(f"Set-Content -Path {_ps_str(tmp)} -Value '' -NoNewline")
        for i in range(0, len(b64), CHUNK):
            self.ps(f"Add-Content -Path {_ps_str(tmp)} -Value '{b64[i:i + CHUNK]}' -NoNewline")
        self.ps(f"""try {{
$bytes = [Convert]::FromBase64String([IO.File]::ReadAllText({_ps_str(tmp)}).Trim())
$col = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
$col.Import($bytes, {_ps_str(pw)}, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet')
$my = New-Object Security.Cryptography.X509Certificates.X509Store('My','LocalMachine'); $my.Open('ReadWrite')
$ca = New-Object Security.Cryptography.X509Certificates.X509Store('CA','LocalMachine'); $ca.Open('ReadWrite')
foreach ($c in $col) {{ if ($c.HasPrivateKey) {{ $c.FriendlyName = {_ps_str(bundle.name)}; $my.Add($c) }} elseif ($c.Subject -ne $c.Issuer) {{ $ca.Add($c) }} }}
$my.Close(); $ca.Close()
}} finally {{ Remove-Item -Force {_ps_str(tmp)} -ErrorAction SilentlyContinue }}""")
        self.log(f"iis: imported {bundle.name} into LocalMachine\\My (+{len(bundle.chain)} chain cert(s) to CA store)")

    def installed_ok(self, bundle):
        f = self._find(bundle.name)
        return bool(f and f.get("key") and f.get("sha256") == bundle.sha256)

    def _endpoint(self, binding):
        host, port = binding.get("host", ""), int(binding.get("port", 443))
        return (f"hostnameport={host}:{port}", True) if host else (f"ipport=0.0.0.0:{port}", False)

    def _current(self, ep):
        if self.jea:
            return self._j("Get-AcrSslCert", Endpoint=ep) or None
        out = self.ps(f"netsh http show sslcert {ep} | Out-String")
        for line in out.splitlines():
            if "Certificate Hash" in line:
                return line.split(":", 1)[1].strip().upper()
        return None

    def _thumb_for(self, name):
        if name.startswith("thumb:"):
            return name[6:]
        f = self._find(name)
        if not f:
            raise AdapterError(f"certificate {name} is not in LocalMachine\\My")
        return f["thumb"]

    def _name_for(self, thumb):
        if self.jea:
            n = self._j("Get-AcrCertName", Thumbprint=thumb)
            return n if n.startswith(self.prefix + "-") else f"thumb:{thumb}"
        n = self.ps(f"(Get-Item Cert:\\LocalMachine\\My\\{thumb} -ErrorAction SilentlyContinue).FriendlyName")
        return n if n.startswith(self.prefix + "-") else f"thumb:{thumb}"

    def bind(self, name, binding):
        if binding.get("type") != "iis-site":
            return super().bind(name, binding)
        site = binding.get("site")
        if site:
            n = self._j("Get-AcrSiteHttpsCount", Site=site) if self.jea else self.ps(f"Import-Module WebAdministration; (Get-WebBinding -Name {_ps_str(site)} -Protocol https | Measure-Object).Count")
            if n.strip() in ("", "0"):
                raise AdapterError(f"IIS site {site!r} has no https binding")
        ep, _ = self._endpoint(binding)
        thumb = self._thumb_for(name)
        prev = self._current(ep)
        verb = "update" if prev else "add"
        if self.jea:
            self._j("Set-AcrSslCert", Endpoint=ep, Thumbprint=thumb)
        else:
            self.ps(f"$r = netsh http {verb} sslcert {ep} certhash={thumb} appid='{IIS_APPID}' certstorename=MY; if ($LASTEXITCODE -ne 0) {{ throw ($r | Out-String) }}")
        now = self._current(ep)
        if (now or "").upper() != thumb.upper():
            raise AdapterError(f"HTTP.sys binding {ep} did not take the new certificate")
        prev_name = self._name_for(prev) if prev else None
        self.log(f"iis: {ep} -> {name} (was {prev_name})")
        return prev_name

    def rollback(self, prev, binding):
        ep, _ = self._endpoint(binding)
        if prev:
            self.bind(prev, binding)
        else:
            self._j("Remove-AcrSslCert", Endpoint=ep) if self.jea else self.ps(f"netsh http delete sslcert {ep} | Out-Null")
            self.log(f"iis: removed binding {ep} (none before)")

    def remove(self, name):
        self.guard_name(name)
        f = self._find(name)
        if not f:
            return
        used = self._j("Get-AcrSslAll") if self.jea else self.ps("netsh http show sslcert | Out-String")
        if f["thumb"].lower() in used.lower():
            raise AdapterError(f"{name} is still bound; not removing")
        self._j("Remove-AcrCert", Thumbprint=f["thumb"]) if self.jea else self.ps(f"Remove-Item -Path Cert:\\LocalMachine\\My\\{f['thumb']} -DeleteKey")
        self.log(f"iis: deleted {name} and its key")

    def inventory(self):
        j = (self._jj("Get-AcrInventory") or []) if self.jea else self.psj(r"""Import-Module WebAdministration
$b = @{}
$cur = $null
foreach ($l in (netsh http show sslcert)) {
  if ($l -match '^\s*(IP:port|Hostname:port)\s*:\s*(.+)$') { $cur = $Matches[2].Trim() }
  elseif ($l -match 'Certificate Hash\s*:\s*(\w+)' -and $cur) { $h = $Matches[1].ToUpper(); if (-not $b[$h]) { $b[$h] = @() }; $b[$h] += "sslcert $cur" }
}
$sites = @{}
foreach ($s in Get-Website) { foreach ($wb in ($s.bindings.Collection | ? protocol -eq 'https')) { $k = ($wb.bindingInformation -split ':'); $ep = if ($k[2]) { "$($k[2]):$($k[1])" } else { "0.0.0.0:$($k[1])" }; $sites[$ep] = $s.name } }
@(Get-ChildItem Cert:\LocalMachine\My | % {
  $u = @($b[$_.Thumbprint.ToUpper()] | ? { $_ } | % { $ep = $_.Substring(8); if ($sites[$ep]) { "iis-site $($sites[$ep]) ($ep)" } else { $_ } })
  @{name=$(if ($_.FriendlyName) { $_.FriendlyName } else { $_.Subject }); der=[Convert]::ToBase64String($_.RawData); key=$_.HasPrivateKey; used=$u}
}) | ConvertTo-Json -Depth 4 -Compress""") or []
        if isinstance(j, dict):
            j = [j]
        rows = []
        for e in j:
            pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(e["der"][i:i + 64] for i in range(0, len(e["der"]), 64)) + "\n-----END CERTIFICATE-----\n"
            rows.append(pem_row(e["name"], pem, has_key=e.get("key"), used_by=e.get("used") or [], location="LocalMachine\\My"))
        return rows

    def plan(self, bundle, binding):
        ep, _ = self._endpoint(binding)
        return [f"WinRM HTTPS to {self.host}:{self.port or 5986} (pinned listener cert), read OS + IIS version",
                f"import {bundle.name} (AES-256 PKCS#12) into LocalMachine\\My, chain into CA store",
                "read back by FriendlyName and compare SHA-256",
                f"netsh http update sslcert {ep} -> new thumbprint (atomic swap); verify",
                f"TLS handshake to {binding.get('verify_host', self.host)}:{binding.get('verify_port', 443)} SNI {binding.get('sni', binding.get('host', ''))} must present the new leaf",
                "on any failure: rebind previous certificate; delete ACR certificates older than the last 2"]
