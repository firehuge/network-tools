"""IIS adapter and AD CS issuer in JEA mode call only the endpoint's visible functions, with typed parameters."""
import json
import re
from pathlib import Path

from app.adapters.iis import IIS

PSM = Path(__file__).resolve().parents[1] / "deploy/windows/jea/ACRJea.psm1"
INSTALL = Path(__file__).resolve().parents[1] / "deploy/windows/jea/Install-AcrJea.ps1"


class FakeJea:
    def __init__(self):
        self.calls, self.bound = [], {}
        self.store = {}

    def call(self, cmd, secret=None, **p):
        self.calls.append((cmd, secret is not None, p))
        if cmd == "Get-AcrInfo":
            return json.dumps({"hostname": "W", "model": "Windows Server", "version": "10", "iis": "10.0", "jea": True})
        if cmd == "Find-AcrCert":
            t = self.store.get(p["FriendlyName"])
            return json.dumps({"thumb": t, "sha256": "x", "key": True}) if t else ""
        if cmd == "Import-AcrPfx":
            self.store[p["FriendlyName"]] = "AB" * 20
            return "imported"
        if cmd == "Get-AcrSslCert":
            return self.bound.get(p["Endpoint"], "")
        if cmd == "Set-AcrSslCert":
            self.bound[p["Endpoint"]] = p["Thumbprint"]; return p["Thumbprint"]
        if cmd == "Get-AcrCertName":
            return next((n for n, t in self.store.items() if t == p["Thumbprint"]), "")
        if cmd == "Get-AcrSiteHttpsCount":
            return "1"
        if cmd == "Remove-AcrSslCert":
            self.bound.pop(p["Endpoint"], None); return "removed"
        raise AssertionError(cmd)


def test_iis_jea_install_bind_rollback():
    ad = IIS("w", 5986, creds={"username": "svc", "password": "p"}, settings={"jea_configuration": "ACR.IIS"}, log=lambda m: None)
    fj = FakeJea(); ad._jc = fj
    assert ad.preflight()["jea"] is True
    class B:  # minimal bundle
        name, chain = "acr-web-v1", []
        def pkcs12(self, pw): return b"x" * 200
    ad.install(B())
    imp = [c for c in fj.calls if c[0] == "Import-AcrPfx"][0]
    assert imp[1] is True and "Password" not in imp[2] and imp[2]["FriendlyName"] == "acr-web-v1"
    prev = ad.bind("acr-web-v1", {"type": "iis-site", "site": "Default Web Site", "host": "web.example.test", "port": 443})
    assert prev is None and fj.bound["hostnameport=web.example.test:443"] == "AB" * 20
    ad.rollback(None, {"type": "iis-site", "host": "web.example.test", "port": 443})
    assert "hostnameport=web.example.test:443" not in fj.bound
    assert all(c[0].startswith(("Get-Acr", "Find-Acr", "Import-Acr", "Set-Acr", "Remove-Acr")) for c in fj.calls)


def test_jea_role_files_expose_only_module_functions():
    psm = PSM.read_text()
    defined = set(re.findall(r"^function ([A-Z][\w-]+)", psm, re.M))
    inst = INSTALL.read_text()
    visible = set(re.findall(r"'([A-Z][a-z]+-Acr\w+)'", inst))
    assert visible and visible <= defined
    assert "Submit-AcrCsr" in visible and "Import-AcrPfx" in visible
    assert "RestrictedRemoteServer" in inst and "NoLanguage" in inst and "TranscriptDirectory" in inst
    # the passphrase travels as a PSCredential (SecureString), never as a plain parameter
    assert "[PSCredential]$Secret" in psm and "$Password" not in psm
    assert "StartsWith('acr-')" in psm  # only ACR-created certificates can be deleted
    assert "AllowedTemplates -notcontains" in psm


def test_adcs_jea_issue_uses_submit(monkeypatch):
    from app.issuers.adcs import AdcsIssuer
    calls = []
    iss = AdcsIssuer("adcs", {"transport": "winrm", "host": "dc", "jea_configuration": "ACR.CertReq", "ca_config": "dc\\CA"},
                     {"username": "u", "password": "p"}, None, lambda s: None)
    monkeypatch.setattr(iss, "_jcall", lambda cmd, **p: calls.append((cmd, p)) or {"out": "RequestId: 9", "id": "9", "cer": "", "p7b": ""})
    import pytest
    with pytest.raises(Exception):
        iss._issue_winrm(b"-----BEGIN CERTIFICATE REQUEST-----\nAA\n-----END CERTIFICATE REQUEST-----\n", ["a"], "ACRDevice", lambda m: None)
    assert calls[0][0] == "Submit-AcrCsr" and calls[0][1]["Template"] == "ACRDevice"


def test_jea_module_imports_what_it_uses():
    psm = PSM.read_text()
    assert "Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility, Microsoft.PowerShell.Security, CimCmdlets" in psm
    assert "$env:TEMP" not in psm  # not set in a JEA session


def test_jea_module_avoids_restricted_proxies():
    # RestrictedRemoteServer replaces Select-Object/Measure-Object with limited proxy functions
    import re as _re
    psm = PSM.read_text()
    assert not _re.search(r"(?<!Utility\\)\b(Select-Object|Measure-Object)\b", psm)
